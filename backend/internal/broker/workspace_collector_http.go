package broker

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
)

const workspaceCollectorPath = "/workspace/v1/collector"

type collectorAuthorization struct {
	source         sourceAuthorization
	stage          uuid.UUID
	proof          artifact.TransferProof
	grant          workspace.PhaseGrant
	interactivePin runtimegrant.RuntimeGrantPin
}

// Recheck the original stage's immutable source identity against the
// currently active collector certificate and current repository policy.
// The stage's short transfer reservation naturally expired once the stage
// finished; it is not an ongoing source grant.
func (b *Broker) collectorLocked(tx *gorm.DB, c workspace.PhaseCredential, grant workspace.PhaseGrant, keys *runtimegrant.RuntimeCapabilityKeyring) (collectorAuthorization, error) {
	var out collectorAuthorization
	current, e := workspace.New(tx).AuthorizePhase(tx.Statement.Context, c, workspace.CollectorProof)
	if e != nil || current != grant || current.Identity.Phase != workspace.Collector {
		return out, ErrDenied
	}
	var session model.Session
	if tx.Take(&session, "id = ?", grant.Ref.SessionID).Error != nil || session.OwnerID == nil || session.TeamID == nil || session.ExecutionAdapter != model.WorkspaceAdapter {
		return out, ErrDenied
	}
	scope := model.Scope{Owner: *session.OwnerID, Team: *session.TeamID}
	var w model.ExecutionWorkspace
	if scope.Rows(tx).Take(&w, "execution_id = ? AND session_id = ?", grant.Ref.ExecutionID, session.ID).Error != nil || w.StageSenderDigest == "" || w.StageSenderDigest != w.StageReceiverDigest {
		return out, ErrDenied
	}
	var receipt model.SourceStageReceipt
	if scope.Rows(tx).Take(&receipt, "execution_id = ? AND session_id = ?", grant.Ref.ExecutionID, session.ID).Error != nil || receipt.State != sourceHandedOff || receipt.HandedOffAt == nil || receipt.StageID == uuid.Nil {
		return out, ErrDenied
	}
	selected, e := b.githubSelect(tx, scope, func(repo artifact.GitHubBinding) bool { return repo.MatchesRepositoryURL(session.Repository) })
	if e != nil {
		return out, e
	}
	auth := sourceAuthorization{ref: SourceStageRef{ExecutionID: grant.Ref.ExecutionID, SessionID: grant.Ref.SessionID, HolderID: grant.Ref.HolderID, Fence: grant.Ref.Fence, Binding: grant.Ref.Binding}, scope: scope, github: selected, repository: session.Repository, commit: session.RepositoryCommit, manifest: w.EnvironmentDigest, resolution: w.ResolutionDigest, revision: w.AccessRevision, scratchMiB: grant.ContentMiB}
	if !sourceReceiptMatches(receipt, auth, receipt.StageID) {
		return out, ErrDenied
	}
	out = collectorAuthorization{source: auth, stage: receipt.StageID, proof: receiptProof(receipt), grant: grant}
	if w.AgentRunMode == env.WorkspaceInteractiveV1 {
		if keys == nil {
			return collectorAuthorization{}, ErrDenied
		}
		out.interactivePin, e = workspace.New(tx).InteractiveCollectorPin(tx.Statement.Context, c)
		if e != nil {
			return collectorAuthorization{}, ErrDenied
		}
	} else if w.AgentRunMode != "" {
		return collectorAuthorization{}, ErrDenied
	}
	return out, nil
}

// WorkspaceCollectorHandler is mounted only on the dedicated phase-mTLS
// listener with the trusted result store. No public API exposes this route.
// A successful response means encrypted candidate plus byte proof were
// committed atomically, never merely buffered in memory.
func (b *Broker) WorkspaceCollectorHandler(authority *workspace.PhaseVerifier, parent string, store *artifact.ResultStore) (http.Handler, error) {
	return b.workspaceCollectorHandler(authority, parent, store, nil)
}

// Only the private interactive installation supplies its independently
// retained control root. The ordinary collector rejects reserved mode.
func (b *Broker) workspaceCollectorHandler(authority *workspace.PhaseVerifier, parent string, store *artifact.ResultStore, keys *runtimegrant.RuntimeCapabilityKeyring) (http.Handler, error) {
	if b == nil || b.github == nil || authority == nil || store == nil || !filepath.IsAbs(parent) {
		return nil, ErrInvalid
	}
	st, e := os.Lstat(parent)
	if e != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return nil, ErrInvalid
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.URL.IsAbs() || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Content-Encoding")) != 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != workspaceCollectorPath {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if v := r.Header.Values("Content-Type"); len(v) != 1 || v[0] != workspaceMediaType {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		c, e := authority.Authenticate(r)
		if e != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		j := workspace.New(b.db)
		grant, e := j.AuthorizePhase(r.Context(), c, workspace.CollectorProof)
		if e != nil || grant.Identity.Phase != workspace.Collector {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		proof, e := decodeWorkspaceStageProof(r.Header.Values(workspaceProofHeader))
		if e != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		limits := artifact.DefaultLimits()
		limits.TotalBytes = min(limits.TotalBytes, grant.ContentMiB<<20)
		limits.FileBytes = min(limits.FileBytes, limits.TotalBytes)
		limits.PatchBytes = min(limits.PatchBytes, limits.TotalBytes)
		capBytes := limits.TotalBytes + (4 << 20) + int64(limits.Files)*13 + 32 + artifact.WorkspaceOutputLimit + 64
		if r.ContentLength > capBytes {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
		defer cancel()
		if e = http.NewResponseController(w).SetReadDeadline(time.Now().Add(2 * time.Minute)); e != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		defer http.NewResponseController(w).SetReadDeadline(time.Time{})
		var auth collectorAuthorization
		e = b.trustedTx(ctx, func(tx *gorm.DB) error { var err error; auth, err = b.collectorLocked(tx, c, grant, keys); return err })
		if e != nil {
			w.WriteHeader(workspaceStageStatus(e))
			return
		}
		guard := func(ctx context.Context) error {
			return b.trustedTx(ctx, func(tx *gorm.DB) error {
				current, err := b.collectorLocked(tx, c, grant, keys)
				if err != nil || current != auth {
					return ErrDenied
				}
				return nil
			})
		}
		var runtimeCanaries [][]byte
		if auth.interactivePin.Generation != uuid.Nil {
			runtimeCanaries, e = keys.StoppedArtifactCanaries(auth.interactivePin)
			if e != nil {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			defer func() {
				for _, c := range runtimeCanaries {
					clear(c)
				}
			}()
		}
		stopped, output, e := artifact.DecodeWorkspaceCollectorTransfer(ctx, http.MaxBytesReader(w, r.Body, capBytes), proof, limits, runtimeCanaries)
		if e != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		defer clear(output)
		token, e := b.GitHubCredentials().Read(ctx, auth.source.scope, auth.source.github.credential)
		if e != nil || guard(ctx) != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		base, e := b.github.StageChecked(ctx, parent, auth.source.github.binding, auth.source.commit, token, limits, nil, guard)
		if e != nil {
			w.WriteHeader(workspaceStageStatus(mapGitHubError(e)))
			return
		}
		defer base.Close()
		if base.Authorization().Tree() != auth.proof.GitTree {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var candidate *artifact.WorkspaceCandidate
		if auth.interactivePin.Generation != uuid.Nil {
			candidate, e = store.PrepareInteractiveWorkspaceCandidate(ctx, base, stopped, proof, output, auth.source.github.credential, token, auth.interactivePin, keys)
		} else {
			candidate, e = store.PrepareWorkspaceCandidate(ctx, base, stopped, proof, output, auth.source.github.credential, token)
		}
		if e != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if e = base.Close(); e != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		// Recheck upstream access after patch construction, and recheck local
		// generation/policy again in the final journal transaction.
		verified, e := b.github.AuthorizeChecked(ctx, auth.source.github.binding, auth.source.commit, token, guard)
		if e != nil || verified.Tree() != auth.proof.GitTree || guard(ctx) != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		transfer, e := uuid.Parse(grant.Identity.PodUID)
		if e != nil || transfer == uuid.Nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		ev := workspaceStageEvidence(grant.Identity, transfer, proof)
		outputProof, e := artifact.ProveWorkspaceOutput(output)
		if e != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		ev.OutputSHA256, ev.OutputBytes = outputProof.SHA256, outputProof.Bytes
		e = j.RecordAuthenticatedTransfer(ctx, c, workspace.CollectorProof, ev, func(tx *gorm.DB, scope model.Scope, session uuid.UUID, kind string, evidence workspace.TransferEvidence) error {
			current, err := b.collectorLocked(tx, c, grant, keys)
			if err != nil || current != auth || scope != auth.source.scope || session != grant.Ref.SessionID || evidence != ev {
				return ErrDenied
			}
			return store.PersistWorkspaceCandidate(tx, scope, session, kind, evidence, candidate)
		})
		if e != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}), nil
}
