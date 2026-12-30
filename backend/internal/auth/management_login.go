package auth

import (
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
)

// CurrentManagementLogin is only for a trusted private-management proxy
// after Tasks has authenticated the browser and selected its effective team.
// It rechecks the cookie, current account and scope; legacy sign-ins must
// sign in again for this operation. Other browser APIs remain unchanged.
func (s *Service) CurrentManagementLogin(r *http.Request) (model.ManagementLogin, error) {
	if s == nil || r == nil {
		return model.ManagementLogin{}, model.ErrManagementLogin
	}
	scope, ok := model.RequestScope(r.Context())
	if !ok || scope.Local() || !scope.Valid() {
		return model.ManagementLogin{}, model.ErrManagementLogin
	}
	user, login, err := s.currentLogin(r)
	if err != nil || user.ID != scope.Owner || login.ManagementID == nil || *login.ManagementID == uuid.Nil || !login.ExpiresAt.After(time.Now()) ||
		scope.CheckMembership(s.db.WithContext(r.Context()), false) != nil {
		return model.ManagementLogin{}, model.ErrManagementLogin
	}
	return model.ManagementLogin{ID: *login.ManagementID, UserID: user.ID, SessionVersion: login.SessionVersion, ExpiresAt: login.ExpiresAt}, nil
}
