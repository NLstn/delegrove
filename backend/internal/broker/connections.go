package broker

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

const pendingLife = 2 * time.Minute
const pending, active, retired = "pending", "active", "retired"

type Broker struct {
	db     *gorm.DB
	vault  Store
	policy Policy
	http   *http.Client
	github *artifact.GitHubMaterializer
}

func New(db *gorm.DB, vault Store, policy Policy) (*Broker, error) {
	return newBroker(db, vault, policy, nil)
}

// NewWithRoots adds an explicitly trusted CA pool for private TLS services.
func NewWithRoots(db *gorm.DB, vault Store, policy Policy, roots *x509.CertPool) (*Broker, error) {
	return newBroker(db, vault, policy, trustedTransport(roots))
}
func newBroker(db *gorm.DB, vault Store, policy Policy, transport http.RoundTripper) (*Broker, error) {
	if db == nil || vault == nil || !validText(vault.Binding(), 128) || policy.validate() != nil {
		return nil, ErrInvalid
	}
	// Copy trusted configuration so the policy cannot be mutated by callers.
	raw, e := json.Marshal(policy)
	if e != nil {
		return nil, ErrInvalid
	}
	var p Policy
	if json.Unmarshal(raw, &p) != nil {
		return nil, ErrInvalid
	}
	return &Broker{db: db.Session(&gorm.Session{Logger: logger.Default.LogMode(logger.Silent)}), vault: vault, policy: p, http: client(transport), github: artifact.NewGitHubMaterializer()}, nil
}

type ConnectionView struct {
	Name           string     `json:"name"`
	Label          string     `json:"label"`
	Audience       string     `json:"audience,omitempty"`
	Revision       int64      `json:"revision"`
	State          string     `json:"state"`
	VerifiedAt     *time.Time `json:"verifiedAt,omitempty"`
	Allowed        bool       `json:"allowed"`
	CleanupPending bool       `json:"cleanupPending"`
}

func (b *Broker) tx(ctx context.Context, scope model.Scope, f func(*gorm.DB) error) error {
	if scope.Local() || !scope.Valid() {
		return ErrDenied
	}
	e := b.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if scope.CheckMembership(tx, true) != nil {
			return ErrDenied
		}
		return f(tx)
	})
	return safeError(e)
}
func safeError(e error) error {
	switch {
	case e == nil:
		return nil
	case errors.Is(e, ErrDenied):
		return ErrDenied
	case errors.Is(e, ErrInvalid):
		return ErrInvalid
	case errors.Is(e, ErrConflict):
		return ErrConflict
	case errors.Is(e, ErrIdentity):
		return ErrIdentity
	default:
		return ErrUnavailable
	}
}
func loadConnection(tx *gorm.DB, scope model.Scope, name string) (model.Connection, error) {
	var c model.Connection
	e := tx.Where("owner_id = ? AND team_id = ? AND name = ?", scope.Owner, scope.Team, name).Take(&c).Error
	if errors.Is(e, gorm.ErrRecordNotFound) {
		return model.Connection{}, nil
	}
	return c, e
}
func (b *Broker) loadActive(tx *gorm.DB, scope model.Scope, name string) (model.Connection, model.VaultGeneration, approved, error) {
	var g model.VaultGeneration
	a, e := b.policy.approval(scope, name)
	if e != nil {
		return model.Connection{}, g, a, e
	}
	c, e := loadConnection(tx, scope, name)
	if e != nil {
		return c, g, a, e
	}
	if c.ID == uuid.Nil || c.GenerationID == nil || c.PolicyDigest != a.digest {
		return c, g, a, ErrDenied
	}
	if e = tx.Take(&g, "id = ?", *c.GenerationID).Error; e != nil {
		return c, g, a, ErrUnavailable
	}
	if g.State != active || g.OwnerID != scope.Owner || g.TeamID != scope.Team || g.ConnectionName != name || g.StoreBinding != b.vault.Binding() {
		return c, g, a, ErrDenied
	}
	return c, g, a, nil
}
func (b *Broker) List(ctx context.Context, scope model.Scope) ([]ConnectionView, error) {
	out := []ConnectionView{}
	e := b.tx(ctx, scope, func(tx *gorm.DB) error {
		var rows []model.Connection
		if e := tx.Where("owner_id = ? AND team_id = ?", scope.Owner, scope.Team).Find(&rows).Error; e != nil {
			return e
		}
		existing := map[string]model.Connection{}
		for _, c := range rows {
			existing[c.Name] = c
		}
		names := map[string]bool{}
		for _, binding := range b.policy.Bindings {
			if _, e := b.policy.approval(scope, binding.Name); e == nil {
				names[binding.Name] = true
			}
		}
		for name := range existing {
			names[name] = true
		}
		for name := range names {
			v := ConnectionView{Name: name, Label: name, State: "disconnected"}
			c := existing[name]
			v.Revision = c.Revision
			v.VerifiedAt = c.VerifiedAt
			if a, e := b.policy.approval(scope, name); e == nil {
				v.Allowed = true
				v.Label = a.binding.Label
				v.Audience = a.binding.Audience
			}
			if c.GenerationID != nil {
				v.State = "reconnect_required"
				if _, _, _, e := b.loadActive(tx, scope, name); e == nil {
					v.State = "connected"
				}
			}
			var count int64
			if e := tx.Model(&model.VaultGeneration{}).Where("owner_id = ? AND team_id = ? AND connection_name = ? AND state = ? AND purged_at IS NULL", scope.Owner, scope.Team, name, retired).Count(&count).Error; e != nil {
				return e
			}
			v.CleanupPending = count > 0
			out = append(out, v)
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
		return nil
	})
	return out, e
}
func (b *Broker) view(ctx context.Context, scope model.Scope, name string) (ConnectionView, error) {
	list, e := b.List(ctx, scope)
	if e != nil {
		return ConnectionView{}, e
	}
	for _, v := range list {
		if v.Name == name {
			return v, nil
		}
	}
	return ConnectionView{}, ErrDenied
}

// Put connects or rotates a credential without ever returning that value.
// An optimistic revision prevents lost updates; an intent precedes all vault
// writes, so interrupted or rejected writes cannot become active.
func (b *Broker) Put(ctx context.Context, scope model.Scope, name string, expected int64, secret string) (ConnectionView, error) {
	if !namePattern.MatchString(name) || expected < 0 || !validSecret(secret) {
		return ConnectionView{}, ErrInvalid
	}
	a, e := b.policy.approval(scope, name)
	if e != nil {
		return ConnectionView{}, e
	}
	gen := model.VaultGeneration{ID: uuid.New(), OwnerID: scope.Owner, TeamID: scope.Team, ConnectionName: name, StoreBinding: b.vault.Binding(), State: pending}
	e = b.tx(ctx, scope, func(tx *gorm.DB) error {
		c, e := loadConnection(tx, scope, name)
		if e != nil {
			return e
		}
		if c.Revision != expected {
			return ErrConflict
		}
		now, e := capacity.Now(tx)
		if e != nil {
			return e
		}
		var pendingWrites int64
		if e = tx.Model(&model.VaultGeneration{}).Where("owner_id = ? AND team_id = ? AND connection_name = ? AND state = ? AND pending_until > ?", scope.Owner, scope.Team, name, pending, now).Count(&pendingWrites).Error; e != nil {
			return e
		}
		if pendingWrites != 0 {
			return ErrConflict
		}
		gen.PendingUntil = now.Add(pendingLife)
		return tx.Create(&gen).Error
	})
	if e != nil {
		return ConnectionView{}, e
	}
	committed := false
	writeAttempted := false
	defer func() {
		if !committed {
			// On a timeout an upstream vault write may still finish. Keep the
			// abandoned intent, wait out its pending deadline, then retry purge.
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			now := time.Now().UTC()
			updates := map[string]any{"state": retired, "retired_at": now}
			if !writeAttempted {
				updates["purged_at"] = now
			}
			_ = b.db.WithContext(cleanupCtx).Model(&model.VaultGeneration{}).Where("id = ? AND state = ?", gen.ID, pending).Updates(updates).Error
		}
	}()
	work, cancel := context.WithTimeout(ctx, b.connectionTimeout(a, 10*time.Second))
	defer cancel()
	var guard func(context.Context) error
	if githubProvider(a.binding.Provider) {
		guard = func(checkCtx context.Context) error {
			return b.tx(checkCtx, scope, func(tx *gorm.DB) error {
				current, e := loadConnection(tx, scope, name)
				if e != nil {
					return e
				}
				if current.Revision != expected {
					return ErrConflict
				}
				now, e := capacity.Now(tx)
				if e != nil {
					return e
				}
				var pendingGen model.VaultGeneration
				if e = tx.Take(&pendingGen, "id = ? AND state = ? AND owner_id = ? AND team_id = ? AND connection_name = ? AND pending_until > ?", gen.ID, pending, scope.Owner, scope.Team, name, now).Error; e != nil {
					return ErrDenied
				}
				if pendingGen.StoreBinding != b.vault.Binding() {
					return ErrDenied
				}
				return nil
			})
		}
	}
	if e = b.verifyConnectionIdentity(work, a, secret, guard); e != nil {
		return ConnectionView{}, e
	}
	if guard != nil {
		if e = guard(work); e != nil {
			return ConnectionView{}, e
		}
	}
	writeAttempted = true
	if e = b.vault.Put(work, gen.ID, secret); e != nil {
		return ConnectionView{}, ErrUnavailable
	}
	var previous *uuid.UUID
	e = b.tx(work, scope, func(tx *gorm.DB) error {
		c, e := loadConnection(tx, scope, name)
		if e != nil {
			return e
		}
		if c.Revision != expected {
			return ErrConflict
		}
		now, e := capacity.Now(tx)
		if e != nil {
			return e
		}
		if !now.Before(gen.PendingUntil) {
			return ErrUnavailable
		}
		result := tx.Model(&model.VaultGeneration{}).Where("id = ? AND state = ? AND pending_until > ?", gen.ID, pending, now).Update("state", active)
		if result.Error != nil || result.RowsAffected != 1 {
			return ErrUnavailable
		}
		if c.GenerationID != nil {
			id := *c.GenerationID
			previous = &id
			result = tx.Model(&model.VaultGeneration{}).Where("id = ? AND state = ? AND owner_id = ? AND team_id = ? AND connection_name = ?", *previous, active, scope.Owner, scope.Team, name).Updates(map[string]any{"state": retired, "retired_at": now, "pending_until": now})
			if result.Error != nil || result.RowsAffected != 1 {
				return ErrUnavailable
			}
		}
		if c.ID == uuid.Nil {
			c = model.Connection{ID: uuid.New(), OwnerID: scope.Owner, TeamID: scope.Team, Name: name, Revision: 1, GenerationID: &gen.ID, PolicyDigest: a.digest, VerifiedAt: &now}
			return tx.Create(&c).Error
		}
		return tx.Model(&c).Updates(map[string]any{"revision": c.Revision + 1, "generation_id": gen.ID, "policy_digest": a.digest, "verified_at": now}).Error
	})
	if e != nil {
		return ConnectionView{}, e
	}
	committed = true
	if previous != nil {
		b.tryPurge(*previous)
	}
	return b.view(ctx, scope, name)
}

// Test is read-only at the provider; strip all response content and recheck
// the same revision and active membership before reporting success.
func (b *Broker) Test(ctx context.Context, scope model.Scope, name string, expected int64) (ConnectionView, error) {
	var c model.Connection
	var g model.VaultGeneration
	var a approved
	e := b.tx(ctx, scope, func(tx *gorm.DB) error {
		var e error
		c, g, a, e = b.loadActive(tx, scope, name)
		if e != nil {
			return e
		}
		if c.Revision != expected {
			return ErrConflict
		}
		return nil
	})
	if e != nil {
		return ConnectionView{}, e
	}
	work, cancel := context.WithTimeout(ctx, b.connectionTimeout(a, 8*time.Second))
	defer cancel()
	guard := func(checkCtx context.Context) error {
		return b.tx(checkCtx, scope, func(tx *gorm.DB) error {
			current, gg, aa, e := b.loadActive(tx, scope, name)
			if e != nil {
				return e
			}
			if current.ID != c.ID || current.Revision != expected || gg.ID != g.ID || aa.digest != a.digest {
				return ErrConflict
			}
			return nil
		})
	}
	if e = guard(work); e != nil {
		return ConnectionView{}, e
	}
	secret, e := b.vault.Read(work, g.ID)
	if e != nil {
		return ConnectionView{}, ErrUnavailable
	}
	if e = b.tx(work, scope, func(tx *gorm.DB) error {
		current, gg, _, e := b.loadActive(tx, scope, name)
		if e != nil {
			return e
		}
		if current.Revision != expected || gg.ID != g.ID {
			return ErrConflict
		}
		return nil
	}); e != nil {
		return ConnectionView{}, e
	}
	if e = b.verifyConnectionIdentity(work, a, secret, guard); e != nil {
		return ConnectionView{}, e
	}
	e = b.tx(work, scope, func(tx *gorm.DB) error {
		current, gg, _, e := b.loadActive(tx, scope, name)
		if e != nil {
			return e
		}
		if current.Revision != expected || gg.ID != g.ID {
			return ErrConflict
		}
		now, e := capacity.Now(tx)
		if e != nil {
			return e
		}
		return tx.Model(&current).Update("verified_at", now).Error
	})
	if e != nil {
		return ConnectionView{}, e
	}
	return b.view(ctx, scope, name)
}

// Disconnect revokes access in the database even while the vault is down.
// Physical destruction is retried and visible as pending cleanup.
func (b *Broker) Disconnect(ctx context.Context, scope model.Scope, name string, expected int64) (ConnectionView, error) {
	var previous *uuid.UUID
	e := b.tx(ctx, scope, func(tx *gorm.DB) error {
		c, e := loadConnection(tx, scope, name)
		if e != nil {
			return e
		}
		if c.ID == uuid.Nil {
			return ErrDenied
		}
		if c.Revision != expected {
			return ErrConflict
		}
		if c.GenerationID == nil {
			return nil
		}
		now, e := capacity.Now(tx)
		if e != nil {
			return e
		}
		id := *c.GenerationID
		previous = &id
		r := tx.Model(&model.VaultGeneration{}).Where("id = ? AND state = ? AND owner_id = ? AND team_id = ? AND connection_name = ?", *previous, active, scope.Owner, scope.Team, name).Updates(map[string]any{"state": retired, "retired_at": now, "pending_until": now})
		if r.Error != nil || r.RowsAffected != 1 {
			return ErrUnavailable
		}
		return tx.Model(&c).Updates(map[string]any{"generation_id": nil, "verified_at": nil, "revision": c.Revision + 1}).Error
	})
	if e != nil {
		return ConnectionView{}, e
	}
	if previous != nil {
		b.tryPurge(*previous)
	}
	return b.view(ctx, scope, name)
}
func (b *Broker) tryPurge(id uuid.UUID) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	_ = b.purge(ctx, id)
}
func (b *Broker) purge(ctx context.Context, id uuid.UUID) error {
	var g model.VaultGeneration
	db := b.db.WithContext(ctx)
	now, e := capacity.Now(db)
	if e != nil {
		return ErrUnavailable
	}
	e = db.Take(&g, "id = ? AND state = ? AND store_binding = ? AND purged_at IS NULL AND pending_until <= ?", id, retired, b.vault.Binding(), now).Error
	if errors.Is(e, gorm.ErrRecordNotFound) {
		return nil
	}
	if e != nil {
		return ErrUnavailable
	}
	if e = b.vault.Delete(ctx, id); e != nil {
		return ErrUnavailable
	}
	return safeError(b.db.WithContext(ctx).Model(&g).Where("state = ? AND store_binding = ?", retired, b.vault.Binding()).Update("purged_at", time.Now().UTC()).Error)
}

// Sweep recovers unfinished intents and retries retired generations after
// vault outages. Generation IDs are unique forever and can never be reused.
func (b *Broker) Sweep(ctx context.Context) error {
	var ids []uuid.UUID
	e := b.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if e := model.LockAccessPolicy(tx); e != nil {
			return e
		}
		now, e := capacity.Now(tx)
		if e != nil {
			return e
		}
		if e = tx.Model(&model.VaultGeneration{}).Where("state = ? AND store_binding = ? AND pending_until <= ?", pending, b.vault.Binding(), now).Updates(map[string]any{"state": retired, "retired_at": now}).Error; e != nil {
			return e
		}
		if e = tx.Model(&model.VaultGeneration{}).Where("state = ? AND store_binding = ? AND pending_until <= ? AND purged_at IS NULL", retired, b.vault.Binding(), now).Order("pending_until").Limit(20).Pluck("id", &ids).Error; e != nil {
			return e
		}
		// Only expunged after expiry; used grants are otherwise retained to
		// disallow replay throughout their lifetime.
		if e = tx.Where("expires_at < ?", now.Add(-time.Hour)).Delete(&model.ConnectionGrant{}).Error; e != nil {
			return e
		}
		return tx.Where("expires_at < ?", now.Add(-time.Hour)).Delete(&model.InferenceTicket{}).Error
	})
	if e != nil {
		return ErrUnavailable
	}
	failed := false
	for _, id := range ids {
		if ctx.Err() != nil {
			return ErrUnavailable
		}
		call, cancel := context.WithTimeout(ctx, 4*time.Second)
		e = b.purge(call, id)
		cancel()
		if e != nil {
			failed = true
		}
	}
	if failed {
		return ErrUnavailable
	}
	return nil
}
