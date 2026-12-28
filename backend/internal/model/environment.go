package model

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// EnvironmentRevision is a private append-only configuration record. The
// latest version in a scope is current; no OData entity or demo/probe
// worker grant exposes the payload. The trusted workspace coordinator
// reads it to revalidate the frozen environment. Every write is serialized
// with session admission.
type EnvironmentRevision struct {
	Scope     string `gorm:"primaryKey;size:16"`
	SourceID  string `gorm:"primaryKey;size:64"`
	Version   int64  `gorm:"primaryKey;autoIncrement:false"`
	Digest    string `gorm:"not null;size:71"`
	Payload   []byte `gorm:"not null"`
	CreatedAt time.Time
}

// SessionEnvironment is the immutable submission receipt. It is not a
// registered entity and is deliberately absent from the demo worker role.
type SessionEnvironment struct {
	SessionID        uuid.UUID `gorm:"type:uuid;primaryKey"`
	ProfileID        uuid.UUID `gorm:"type:uuid;not null"`
	ProfileVersion   int       `gorm:"not null"`
	OwnerID          uuid.UUID `gorm:"type:uuid;not null"`
	TeamID           uuid.UUID `gorm:"type:uuid;not null"`
	ManifestDigest   string    `gorm:"not null;size:71"`
	ResolutionDigest string    `gorm:"not null;size:71"`
	Payload          []byte    `gorm:"not null"`
	CreatedAt        time.Time
}

var ErrEnvironmentUnavailable = errors.New("approved environment is unavailable")

// A bundle is supplied only by the trusted local administration command,
// never as an HTTP request. The scope IDs of team and personal revisions
// are derived from existing database identities, not trusted from payload.
type EnvironmentBundle struct {
	Platform     *env.PlatformPolicy     `json:"platform"`
	Teams        []TeamEnvironment       `json:"teams"`
	Profiles     []PersonalEnvironment   `json:"profiles"`
	Repositories []RepositoryEnvironment `json:"repositories"`
}
type TeamEnvironment struct {
	TeamID        uuid.UUID       `json:"teamId"`
	Version       int64           `json:"version"`
	AllowedModels []string        `json:"allowedModels"`
	AllowedAssets []env.AssetRef  `json:"allowedAssets"`
	Defaults      env.Preferences `json:"defaults"`
}
type PersonalEnvironment struct {
	ProfileID   uuid.UUID       `json:"profileId"`
	OwnerID     uuid.UUID       `json:"ownerId"`
	Name        string          `json:"name"`
	Version     int64           `json:"version"`
	Preferences env.Preferences `json:"preferences"`
}
type RepositoryEnvironment struct {
	TeamID      uuid.UUID       `json:"teamId"`
	Repository  string          `json:"repository"`
	Commit      string          `json:"commit"`
	Version     int64           `json:"version"`
	Preferences env.Preferences `json:"preferences"`
}

const platformEnvironmentID = "platform"

func payloadDigest(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}
func quietEnvironmentDB(db *gorm.DB) *gorm.DB {
	// No config or credential reference payloads in SQL error logs.
	return db.Session(&gorm.Session{NewDB: true, Logger: logger.Default.LogMode(logger.Silent)})
}
func readRevision[T any](db *gorm.DB, scope, id string, version int64) (T, error) {
	var zero T
	var row EnvironmentRevision
	q := quietEnvironmentDB(db).Where("scope = ? AND source_id = ?", scope, id)
	if version > 0 {
		q = q.Where("version = ?", version)
	}
	if err := q.Order("version DESC").Take(&row).Error; err != nil {
		return zero, err
	}
	if row.Digest != payloadDigest(row.Payload) {
		return zero, ErrEnvironmentUnavailable
	}
	value, err := env.DecodeStrict[T](bytes.NewReader(row.Payload))
	if err != nil {
		return zero, ErrEnvironmentUnavailable
	}
	// The contents must identify the exact immutable row, not just carry
	// a syntactically valid document.
	var scopeID string
	var revision int64
	switch v := any(value).(type) {
	case env.PlatformPolicy:
		scopeID, revision = v.ID, v.Version
	case env.TeamPolicy:
		scopeID, revision = v.ID, v.Version
	case env.Revision:
		if v.Scope != scope {
			return zero, ErrEnvironmentUnavailable
		}
		scopeID, revision = v.ID, v.Version
	default:
		return zero, ErrEnvironmentUnavailable
	}
	if scopeID != id || revision != row.Version {
		return zero, ErrEnvironmentUnavailable
	}
	return value, nil
}

// Append only. An exact replay of the current immutable revision is
// idempotent; an old version or a changed payload at the same version
// cannot silently roll back/update the current configuration.
func storeRevision(db *gorm.DB, scope, id string, version int64, value any) error {
	if version <= 0 {
		return ErrEnvironmentUnavailable
	}
	b, err := json.Marshal(value)
	if err != nil || len(b) > 1024*1024 {
		return ErrEnvironmentUnavailable
	}
	d := payloadDigest(b)
	db = quietEnvironmentDB(db)
	var latest EnvironmentRevision
	err = db.Where("scope = ? AND source_id = ?", scope, id).Order("version DESC").Take(&latest).Error
	if err == nil {
		if latest.Version == version && latest.Digest == d && bytes.Equal(latest.Payload, b) {
			return nil
		}
		if latest.Version >= version {
			return fmt.Errorf("environment revision must be immutable and increasing")
		}
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		return err
	}
	return db.Create(&EnvironmentRevision{Scope: scope, SourceID: id, Version: version, Digest: d, Payload: b}).Error
}

func currentPlatform(db *gorm.DB) (env.PlatformPolicy, error) {
	return readRevision[env.PlatformPolicy](db, "platform", platformEnvironmentID, 0)
}
func currentTeam(db *gorm.DB, team uuid.UUID) (env.TeamPolicy, error) {
	return readRevision[env.TeamPolicy](db, "team", team.String(), 0)
}
func repositoryEnvironmentKey(team uuid.UUID, repository, commit string) string {
	// GitHub's HTTPS owner/repo paths are case-insensitive, and the optional
	// .git suffix denotes the same repository. Bind to team AND exact commit.
	canonical := strings.TrimSuffix(strings.ToLower(repository), ".git")
	sum := sha256.Sum256([]byte(team.String() + "\x00" + canonical + "\x00" + commit))
	return "repo-" + base64.RawURLEncoding.EncodeToString(sum[:])
}
func neutralTeam() env.TeamPolicy { return env.TeamPolicy{ID: "catalog-validation", Version: 1} }

// InstallEnvironmentBundle is the trusted provisioning foundation (#20).
// All updates are atomic and serialized against native session creation.
// It deliberately does not enable a user-facing settings API or real runner.
func InstallEnvironmentBundle(db *gorm.DB, b EnvironmentBundle) error {
	if b.Platform == nil && len(b.Teams)+len(b.Profiles)+len(b.Repositories) == 0 {
		return fmt.Errorf("empty environment bundle")
	}
	if len(b.Teams) > 256 || len(b.Profiles) > 256 || len(b.Repositories) > 256 {
		return fmt.Errorf("environment bundle too large")
	}
	return quietEnvironmentDB(db).Transaction(func(tx *gorm.DB) error {
		if err := LockAccessPolicy(tx); err != nil {
			return err
		}
		if b.Platform != nil {
			if b.Platform.ID != platformEnvironmentID {
				return fmt.Errorf("platform policy must use ID platform")
			}
			if _, err := env.Resolve(*b.Platform, neutralTeam(), nil, nil); err != nil {
				return err
			}
			if err := storeRevision(tx, "platform", platformEnvironmentID, b.Platform.Version, *b.Platform); err != nil {
				return err
			}
		}
		policy, err := currentPlatform(tx)
		if err != nil {
			return ErrEnvironmentUnavailable
		}
		seen := map[string]bool{}
		for _, item := range b.Teams {
			key := "team:" + item.TeamID.String()
			if item.TeamID == uuid.Nil || seen[key] {
				return ErrEnvironmentUnavailable
			}
			seen[key] = true
			var count int64
			if err := tx.Model(&Team{}).Where("id = ?", item.TeamID).Count(&count).Error; err != nil || count != 1 {
				return ErrEnvironmentUnavailable
			}
			t := env.TeamPolicy{ID: item.TeamID.String(), Version: item.Version, AllowedModels: item.AllowedModels, AllowedAssets: item.AllowedAssets, Defaults: item.Defaults}
			if _, err := env.Resolve(policy, t, nil, nil); err != nil {
				return err
			}
			if err := storeRevision(tx, "team", t.ID, t.Version, t); err != nil {
				return err
			}
		}
		for _, item := range b.Profiles {
			key := "profile:" + item.ProfileID.String()
			item.Name = strings.TrimSpace(item.Name)
			if item.ProfileID == uuid.Nil || item.OwnerID == uuid.Nil || item.Name == "" || len(item.Name) > 120 || item.Version <= 0 || item.Version > math.MaxInt32 || seen[key] {
				return ErrEnvironmentUnavailable
			}
			seen[key] = true
			var count int64
			if err := tx.Model(&User{}).Where("id = ? AND suspended = ?", item.OwnerID, false).Count(&count).Error; err != nil || count != 1 {
				return ErrEnvironmentUnavailable
			}
			v := env.Revision{Scope: "user", ID: item.ProfileID.String(), Version: item.Version, Preferences: item.Preferences}
			resolved, err := env.Resolve(policy, neutralTeam(), &v, nil)
			if err != nil {
				return err
			}
			var profile Profile
			err = tx.Where("id = ?", item.ProfileID).Take(&profile).Error
			if errors.Is(err, gorm.ErrRecordNotFound) {
				profile = Profile{ID: item.ProfileID, OwnerID: &item.OwnerID, Name: item.Name, Model: resolved.Manifest.ModelAlias, Version: int(item.Version)}
				// Display an inherited model as policy-controlled rather than
				// promising a platform default that the selected team can change.
				if item.Preferences.Model == nil {
					profile.Model = "policy-default"
				}
				if err := tx.Create(&profile).Error; err != nil {
					return err
				}
			} else if err != nil {
				return err
			} else {
				if profile.OwnerID == nil || *profile.OwnerID != item.OwnerID || profile.TeamID != nil || profile.SharedDefault || int64(profile.Version) > item.Version {
					return fmt.Errorf("personal profile ownership or revision conflict")
				}
				if profile.Version == int(item.Version) && profile.Name != item.Name {
					return fmt.Errorf("personal profile revision must not be changed")
				}
				display := resolved.Manifest.ModelAlias
				if item.Preferences.Model == nil {
					display = "policy-default"
				}
				if err := tx.Model(&profile).Updates(map[string]any{"name": item.Name, "model": display, "version": int(item.Version)}).Error; err != nil {
					return err
				}
			}
			if err := storeRevision(tx, "user", v.ID, v.Version, v); err != nil {
				return err
			}
		}
		for _, item := range b.Repositories {
			if item.TeamID == uuid.Nil || !ValidateRepository(item.Repository) || !env.ValidateCommit(item.Commit) {
				return ErrEnvironmentUnavailable
			}
			id := repositoryEnvironmentKey(item.TeamID, item.Repository, item.Commit)
			if seen["repo:"+id] {
				return ErrEnvironmentUnavailable
			}
			seen["repo:"+id] = true
			t, err := currentTeam(tx, item.TeamID)
			if err != nil {
				return ErrEnvironmentUnavailable
			}
			v := env.Revision{Scope: "repository", ID: id, Version: item.Version, Commit: item.Commit, Preferences: item.Preferences}
			if _, err := env.Resolve(policy, t, nil, &v); err != nil {
				return err
			}
			if err := storeRevision(tx, "repository", id, v.Version, v); err != nil {
				return err
			}
		}
		return nil
	})
}

// compileEnvironment is invoked under the membership/access-policy lock in
// native go-odata creation. Missing catalog is explicitly supported only for
// legacy demo profiles: those sessions have NO runnable manifest.
func compileEnvironment(db *gorm.DB, s *Session, scope Scope, profile Profile) (*SessionEnvironment, error) {
	if scope.Local() {
		return nil, nil
	}
	p, err := currentPlatform(db)
	if errors.Is(err, gorm.ErrRecordNotFound) && profile.OwnerID == nil && s.RepositoryCommit == "" {
		return nil, nil
	}
	if err != nil {
		return nil, ErrEnvironmentUnavailable
	}
	t, err := currentTeam(db, scope.Team)
	if err != nil {
		return nil, ErrEnvironmentUnavailable
	}
	var personal, repository *env.Revision
	if profile.OwnerID != nil {
		if *profile.OwnerID != scope.Owner {
			return nil, ErrEnvironmentUnavailable
		}
		v, err := readRevision[env.Revision](db, "user", profile.ID.String(), int64(profile.Version))
		if err != nil {
			return nil, ErrEnvironmentUnavailable
		}
		personal = &v
	}
	if s.RepositoryCommit != "" {
		id := repositoryEnvironmentKey(scope.Team, s.Repository, s.RepositoryCommit)
		v, err := readRevision[env.Revision](db, "repository", id, 0)
		if err == nil {
			repository = &v
		} else if !errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrEnvironmentUnavailable
		}
		if repository != nil && repository.Commit != s.RepositoryCommit {
			return nil, ErrEnvironmentUnavailable
		}
	}
	r, err := env.Resolve(p, t, personal, repository)
	if err != nil {
		return nil, ErrEnvironmentUnavailable
	}
	b, err := json.Marshal(r)
	if err != nil || len(b) > 1024*1024 {
		return nil, ErrEnvironmentUnavailable
	}
	s.Model = r.Manifest.ModelAlias
	s.EnvironmentDigest = r.ManifestDigest
	return &SessionEnvironment{SessionID: s.ID, ProfileID: profile.ID, ProfileVersion: profile.Version, OwnerID: scope.Owner, TeamID: scope.Team,
		ManifestDigest: r.ManifestDigest, ResolutionDigest: r.ResolutionDigest, Payload: b}, nil
}

// CheckSessionEnvironment is an internal, trusted prelaunch prerequisite.
// It reads the exact persisted snapshot, verifies its scope/current policy,
// and never recompiles using changed preferences. The caller must own a
// transaction using the AccessPolicy lock and separately fence workload
// creation and validate the materialized checkout and broker.
func CheckSessionEnvironment(db *gorm.DB, sessionID uuid.UUID, scope Scope) (env.Resolution, error) {
	fail := func() (env.Resolution, error) { return env.Resolution{}, ErrEnvironmentUnavailable }
	if scope.Local() || !scope.Valid() || sessionID == uuid.Nil {
		return fail()
	}
	db = quietEnvironmentDB(db)
	if err := scope.CheckMembership(db, true); err != nil {
		return fail()
	}
	var s Session
	if err := scope.Rows(db.Model(&Session{})).Select("id", "owner_id", "team_id", "profile_id", "profile_version", "repository", "repository_commit", "environment_digest", "model", "runner_mode").Take(&s, "id = ?", sessionID).Error; err != nil {
		return fail()
	}
	if !scope.Owns(&s) || s.RunnerMode != "shared" || s.EnvironmentDigest == "" || !env.ValidateCommit(s.RepositoryCommit) {
		return fail()
	}
	var profile Profile
	if err := scope.Profiles(db.Model(&Profile{})).Take(&profile, "id = ?", s.ProfileID).Error; err != nil {
		return fail()
	}
	var row SessionEnvironment
	if err := quietEnvironmentDB(db).Take(&row, "session_id = ?", s.ID).Error; err != nil {
		return fail()
	}
	if row.OwnerID != scope.Owner || row.TeamID != scope.Team || row.ProfileID != s.ProfileID || row.ProfileVersion != s.ProfileVersion || row.ManifestDigest != s.EnvironmentDigest {
		return fail()
	}
	r, err := env.DecodeStrict[env.Resolution](bytes.NewReader(row.Payload))
	if err != nil || r.ManifestDigest != row.ManifestDigest || r.ResolutionDigest != row.ResolutionDigest || r.Manifest.ModelAlias != s.Model {
		return fail()
	}
	hasPersonal := false
	for _, src := range r.Sources {
		var historical EnvironmentRevision
		if err := quietEnvironmentDB(db).Take(&historical, "scope = ? AND source_id = ? AND version = ?", src.Scope, src.ID, src.Version).Error; err != nil || historical.Digest != src.Digest || payloadDigest(historical.Payload) != src.Digest {
			return fail()
		}
		if src.Scope == "user" {
			hasPersonal = true
		}
		if src.Scope == "user" && (src.ID != s.ProfileID.String() || src.Version != int64(s.ProfileVersion)) {
			return fail()
		}
		if src.Scope == "repository" && (src.Commit != s.RepositoryCommit || src.ID != repositoryEnvironmentKey(scope.Team, s.Repository, s.RepositoryCommit)) {
			return fail()
		}
	}
	if hasPersonal != (profile.OwnerID != nil) {
		return fail()
	}
	p, err := currentPlatform(db)
	if err != nil {
		return fail()
	}
	t, err := currentTeam(db, scope.Team)
	if err != nil {
		return fail()
	}
	if err = env.AuthorizeSnapshot(r, p, t); err != nil {
		return fail()
	}
	return r, nil
}
