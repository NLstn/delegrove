package auth

import (
	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/access"
	"github.com/nlstn/delegrove/backend/internal/model"
	"net/http"
)

func (s *Service) registerQuotas(mux *http.ServeMux) {
	mux.HandleFunc("GET /access/quotas/platform", s.accessRead(s.getPlatformQuota))
	mux.HandleFunc("PUT /access/quotas/platform", s.accessMutation(s.setPlatformQuota))
	mux.HandleFunc("GET /access/quotas/teams/{team}", s.accessRead(s.getTeamQuota))
	mux.HandleFunc("PUT /access/quotas/teams/{team}", s.accessMutation(s.setTeamQuota))
	mux.HandleFunc("GET /access/quotas/users/{user}", s.accessRead(s.getUserQuota))
	mux.HandleFunc("PUT /access/quotas/users/{user}", s.accessMutation(s.setUserQuota))
	mux.HandleFunc("GET /access/quotas/teams/{team}/members/{user}", s.accessRead(s.getMemberQuota))
	mux.HandleFunc("PUT /access/quotas/teams/{team}/members/{user}", s.accessMutation(s.setMemberQuota))
	mux.HandleFunc("GET /access/quotas/effective", s.accessRead(s.getEffectiveQuota))
}
func quotaID(w http.ResponseWriter, raw string) (uuid.UUID, bool) {
	id, err := uuid.Parse(raw)
	if err != nil || id == uuid.Nil {
		writeAccessError(w, access.ErrInvalid)
		return uuid.Nil, false
	}
	return id, true
}
func quotaWrite(w http.ResponseWriter, err error) {
	if err != nil {
		writeAccessError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
func (s *Service) getPlatformQuota(w http.ResponseWriter, r *http.Request, actor uuid.UUID) {
	v, err := s.access.GetPlatformQuota(r.Context(), actor)
	directoryResponse(w, v, err)
}
func (s *Service) setPlatformQuota(w http.ResponseWriter, r *http.Request, actor uuid.UUID) {
	var v model.PlatformQuotaConfig
	if decodeAccess(w, r, &v) {
		quotaWrite(w, s.access.SetPlatformQuota(r.Context(), actor, v))
	}
}
func (s *Service) getTeamQuota(w http.ResponseWriter, r *http.Request, actor uuid.UUID) {
	team, ok := quotaID(w, r.PathValue("team"))
	if !ok {
		return
	}
	v, err := s.access.GetTeamQuota(r.Context(), actor, team)
	directoryResponse(w, v, err)
}
func (s *Service) setTeamQuota(w http.ResponseWriter, r *http.Request, actor uuid.UUID) {
	team, ok := quotaID(w, r.PathValue("team"))
	if !ok {
		return
	}
	var v model.TeamQuotaConfig
	if decodeAccess(w, r, &v) {
		quotaWrite(w, s.access.SetTeamQuota(r.Context(), actor, team, v))
	}
}
func (s *Service) getUserQuota(w http.ResponseWriter, r *http.Request, actor uuid.UUID) {
	user, ok := quotaID(w, r.PathValue("user"))
	if !ok {
		return
	}
	v, err := s.access.GetUserQuota(r.Context(), actor, user)
	directoryResponse(w, v, err)
}
func (s *Service) setUserQuota(w http.ResponseWriter, r *http.Request, actor uuid.UUID) {
	user, ok := quotaID(w, r.PathValue("user"))
	if !ok {
		return
	}
	var v model.QuotaLimits
	if decodeAccess(w, r, &v) {
		quotaWrite(w, s.access.SetUserQuota(r.Context(), actor, user, v))
	}
}
func (s *Service) getMemberQuota(w http.ResponseWriter, r *http.Request, actor uuid.UUID) {
	team, ok := quotaID(w, r.PathValue("team"))
	if !ok {
		return
	}
	user, ok := quotaID(w, r.PathValue("user"))
	if !ok {
		return
	}
	v, err := s.access.GetMemberQuota(r.Context(), actor, team, user)
	directoryResponse(w, v, err)
}
func (s *Service) setMemberQuota(w http.ResponseWriter, r *http.Request, actor uuid.UUID) {
	team, ok := quotaID(w, r.PathValue("team"))
	if !ok {
		return
	}
	user, ok := quotaID(w, r.PathValue("user"))
	if !ok {
		return
	}
	var v model.MemberQuotaConfig
	if decodeAccess(w, r, &v) {
		quotaWrite(w, s.access.SetMemberQuota(r.Context(), actor, team, user, v))
	}
}
func (s *Service) getEffectiveQuota(w http.ResponseWriter, r *http.Request, actor uuid.UUID) {
	team, ok := quotaID(w, r.URL.Query().Get("team"))
	if !ok {
		return
	}
	v, err := s.access.EffectiveQuota(r.Context(), actor, team)
	directoryResponse(w, v, err)
}
