package auth

import (
	"net/http"

	"github.com/nlstn/delegrove/backend/internal/artifact"
)

// ArtifactHandler composes the standard OIDC cookie and team authorization
// with the trusted result service. A nil store exposes no artifact; an
// explicitly configured store rechecks live repository access on every read.
func (s *Service) ArtifactHandler(store *artifact.ResultStore) http.Handler {
	return s.Tasks(store.Handler())
}
