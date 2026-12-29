package broker

import (
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runner"
	"gorm.io/gorm"
)

// The private initial request is a trigger only. The guard recomputes the
// exact frozen, preactivation-approved input digest from the original owner
// submission inside the same transaction as the first encrypted message.
// The existing bound-native/source guard proves the current authorized
// installation, grant, source and exact native session, not a caller scope.
func interactiveInitialGuard(live interactive.LiveGuard, authorized interactiveSourceAuthorization) interactive.InitialMessageGuard {
	return func(tx *gorm.DB) (interactive.Scope, string, error) {
		scope, e := live(tx)
		if e != nil {
			return interactive.Scope{}, "", ErrDenied
		}
		owner := model.Scope{Owner: scope.OwnerID, Team: scope.TeamID}
		var session model.Session
		if e = owner.Rows(tx).Select("id", "owner_id", "team_id", "prompt", "environment_digest", "model").Take(&session, "id = ?", scope.SessionID).Error; e != nil {
			return interactive.Scope{}, "", ErrDenied
		}
		frozen, e := model.CheckSessionEnvironment(tx, scope.SessionID, owner)
		if e != nil || session.EnvironmentDigest != frozen.ManifestDigest || session.Model != frozen.Manifest.ModelAlias || frozen.ManifestDigest != authorized.source.manifest || frozen.ResolutionDigest != authorized.source.resolution || len(frozen.Manifest.MCP)+len(frozen.Manifest.Instructions)+len(frozen.Manifest.Skills)+len(frozen.Manifest.Plugins) != 0 {
			return interactive.Scope{}, "", ErrDenied
		}
		raw, digest, e := runner.EncodeWorkspaceAgentInput(runner.WorkspaceAgentInput{Resolution: frozen, Prompt: session.Prompt, RunMode: env.WorkspaceInteractiveV1})
		defer clear(raw)
		if e != nil || digest != authorized.pin.Binding.InputDigest {
			return interactive.Scope{}, "", ErrDenied
		}
		return scope, session.Prompt, nil
	}
}
