package auth

import (
	"net/http"

	"github.com/nlstn/delegrove/backend/internal/artifact"
)

// ArtifactHandler composes the standard OIDC cookie and team authorization
// with the trusted result service. Do not mount production routes until the
// credential resolver and stopped-workspace coordinator are configured.
func (s *Service) ArtifactHandler(store *artifact.ResultStore) http.Handler {
	return s.Tasks(store.Handler())
}
