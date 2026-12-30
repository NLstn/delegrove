package artifact

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

// The private publication service supplies this only after verifying a
// purpose-separated request, or when consuming a login-bound durable
// approval. The browser never supplies a login identifier as authority.
type publicationLogin struct {
	scope   model.Scope
	id      uuid.UUID
	version uint64
	until   time.Time
}
type publicationLoginKey struct{}

func withPublicationLogin(ctx context.Context, login publicationLogin) context.Context {
	return context.WithValue(ctx, publicationLoginKey{}, login)
}
func contextPublicationLogin(ctx context.Context) (publicationLogin, bool) {
	login, ok := ctx.Value(publicationLoginKey{}).(publicationLogin)
	return login, ok
}
func (g publicationLogin) checkLocked(tx *gorm.DB, scope model.Scope) error {
	if tx == nil || !scope.Valid() || scope.Local() || g.scope != scope || g.id == uuid.Nil || g.until.IsZero() {
		return ErrArtifactDenied
	}
	var now time.Time
	if tx.Raw("SELECT clock_timestamp()").Scan(&now).Error != nil || !now.Before(g.until) {
		return ErrArtifactDenied
	}
	if model.CheckManagementLoginLocked(tx, g.id, scope, g.version) != nil {
		return ErrArtifactDenied
	}
	return nil
}

// Check the live login inside the same membership/policy locked transaction
// before and after the operation. ResultStore callers that are not private
// publication operations never carry this context marker.
func publicationLoginLocked(ctx context.Context, tx *gorm.DB, scope model.Scope) error {
	if g, ok := contextPublicationLogin(ctx); ok {
		return g.checkLocked(tx, scope)
	}
	return nil
}

// The verified owner login becomes part of the immutable durable approval.
// The short wire proof must be current when approval is recorded; later
// work checks the original login's database lifetime and approval expiry,
// never the expired transport proof. Historical read-only status does not
// depend on the old login still being active.
func (p PublicationIntent) validLoginBinding() bool {
	if p.LoginID == "" {
		return p.LoginVersion == 0
	}
	id, e := uuid.Parse(p.LoginID)
	return e == nil && id != uuid.Nil && id.String() == p.LoginID
}
func (p *PublicationIntent) bindOwnerLogin(ctx context.Context) error {
	if g, ok := contextPublicationLogin(ctx); ok {
		if g.scope != p.Review.Scope || g.id == uuid.Nil {
			return ErrArtifactDenied
		}
		p.LoginID, p.LoginVersion = g.id.String(), g.version
	}
	return nil
}
func (p PublicationIntent) sameOwnerLogin(ctx context.Context) bool {
	g, ok := contextPublicationLogin(ctx)
	if !ok {
		return p.LoginID == "" && p.LoginVersion == 0
	}
	return g.scope == p.Review.Scope && g.id.String() == p.LoginID && g.version == p.LoginVersion
}
func (p PublicationIntent) durableLogin() (publicationLogin, bool) {
	if !p.validLoginBinding() || p.LoginID == "" {
		return publicationLogin{}, false
	}
	id, e := uuid.Parse(p.LoginID)
	if e != nil {
		return publicationLogin{}, false
	}
	return publicationLogin{scope: p.Review.Scope, id: id, version: p.LoginVersion, until: time.UnixMilli(p.ExpiresMillis)}, true
}
func (p PublicationIntent) checkDurableLoginLocked(tx *gorm.DB) error {
	if !p.validLoginBinding() {
		return ErrArtifactDenied
	}
	if g, ok := p.durableLogin(); ok {
		return g.checkLocked(tx, p.Review.Scope)
	}
	return nil
}
func (p PublicationIntent) withDurableLogin(ctx context.Context) (context.Context, error) {
	if !p.validLoginBinding() {
		return ctx, ErrArtifactDenied
	}
	g, bound := p.durableLogin()
	if prior, ok := contextPublicationLogin(ctx); ok {
		if !bound || prior.scope != g.scope || prior.id != g.id || prior.version != g.version {
			return ctx, ErrArtifactDenied
		}
		if prior.until.Before(g.until) {
			g.until = prior.until
		}
	}
	if bound {
		return withPublicationLogin(ctx, g), nil
	}
	return ctx, nil
}
