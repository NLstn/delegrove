package broker

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/interactive"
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
	stoppedSuspend interactive.StoppedSuspendEvidence
	restored       restoredCollectorAuthorization
}

type suspendedCollectionKeys struct {
	native    *interactive.Keyring
	workspace *artifact.WorkspaceCheckpointCipher
}

// Recheck the original stage's immutable source identity against the
// currently active collector certificate and current repository policy.
// The stage's short transfer reservation naturally expired once the stage
// finished; it is not an ongoing source grant.
func (b *Broker) collectorLocked(tx *gorm.DB, c workspace.PhaseCredential, grant workspace.PhaseGrant, keys *runtimegrant.RuntimeCapabilityKeyring, suspended *suspendedCollectionKeys, resume *resumeStageKeys, sourceToken string) (collectorAuthorization, error) {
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
	link, ok := receiptResumeLink(receipt)
	if !ok || (!link.empty() && (resume == nil || keys == nil || grant.Suspended || w.AgentRunMode != env.WorkspaceInteractiveV1)) {
		return out, ErrDenied
	}
	auth.resume = link

	if !sourceReceiptMatches(receipt, auth, receipt.StageID) || !sourceHandoffMatchesWorkspace(tx, w, receipt) {
		return out, ErrDenied
	}
	out = collectorAuthorization{source: auth, stage: receipt.StageID, proof: receiptBaseProof(receipt), grant: grant}
	if w.AgentRunMode == env.WorkspaceInteractiveV1 {
		if keys == nil {
			return collectorAuthorization{}, ErrDenied
		}
		if grant.Suspended {
			if suspended == nil || suspended.native == nil || suspended.workspace == nil {
				return collectorAuthorization{}, ErrDenied
			}
			var modelPin model.InteractiveModelPin
			out.interactivePin, modelPin, e = workspace.New(tx).InteractiveSuspendedCollectorPin(tx.Statement.Context, c)
			if e != nil {
				return collectorAuthorization{}, ErrDenied
			}
			// Current model policy is checked as well as independent
			// current source and historical stopped generation.
			if !b.currentSuspendedModelPin(tx, scope, modelPin) {
				return collectorAuthorization{}, ErrDenied
			}

			canaries, err := keys.StoppedArtifactCanaries(out.interactivePin)
			if err != nil {
				return collectorAuthorization{}, ErrDenied
			}
			if sourceToken != "" {
				canaries = append(canaries, []byte(sourceToken))
			}
			defer func() {
				for _, value := range canaries {
					clear(value)
				}
			}()
			scopePin := out.interactivePin.Binding.Scope
			nativeScope := interactive.NativeScope{Scope: interactive.Scope{SessionID: scopePin.SessionID, ExecutionID: scopePin.ExecutionID, OwnerID: scopePin.OwnerID, TeamID: scopePin.TeamID, Fence: scopePin.Fence}, Generation: out.interactivePin.Generation}
			// All current source/policy and opaque collector checks
			// above are inside this same transaction. The historical
			// verifier independently rechecks every persisted stop fact
			// and opens the retained authenticated native candidate.
			out.stoppedSuspend, e = suspended.native.VerifyStoppedSuspendInTransaction(tx, func(*gorm.DB) (interactive.NativeScope, error) { return nativeScope, nil }, canaries)
			if e != nil || out.stoppedSuspend.Scope != nativeScope {
				return collectorAuthorization{}, ErrDenied
			}
		} else {
			out.interactivePin, e = workspace.New(tx).InteractiveCollectorPin(tx.Statement.Context, c)
			if e != nil {
				return collectorAuthorization{}, ErrDenied
			}
		}
		if !link.empty() {
			out.restored, e = b.restoredCollectorLocked(tx, grant, w, receipt, auth, out.interactivePin, resume, sourceToken)
			if e != nil {
				return collectorAuthorization{}, ErrDenied
			}
		}

	} else if w.AgentRunMode != "" || grant.Suspended {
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
func (b *Broker) workspaceCollectorHandler(authority *workspace.PhaseVerifier, parent string, store *artifact.ResultStore, keys *runtimegrant.RuntimeCapabilityKeyring, suspension ...*suspendedCollectionKeys) (http.Handler, error) {
	return b.workspaceCollectorHandlerWithResume(authority, parent, store, keys, nil, suspension...)
}

func (b *Broker) workspaceCollectorHandlerWithResume(authority *workspace.PhaseVerifier, parent string, store *artifact.ResultStore, keys *runtimegrant.RuntimeCapabilityKeyring, resume *resumeStageKeys, suspension ...*suspendedCollectionKeys) (http.Handler, error) {
	if resume != nil && (resume.runtime != keys || resume.native == nil || resume.workspace == nil || len(suspension) != 1 || suspension[0] == nil || suspension[0].native != resume.native || suspension[0].workspace != resume.workspace) {
		return nil, ErrInvalid
	}
	if b == nil || b.github == nil || authority == nil || store == nil || !filepath.IsAbs(parent) {
		return nil, ErrInvalid
	}
	var suspend *suspendedCollectionKeys
	if len(suspension) > 1 {
		return nil, ErrInvalid
	}
	if len(suspension) == 1 {
		suspend = suspension[0]
		if suspend == nil || suspend.native == nil || suspend.workspace == nil || keys == nil {
			return nil, ErrInvalid
		}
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
		if grant.Suspended {
			if suspend == nil {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			limits.TotalBytes = min(limits.TotalBytes, artifact.MaxWorkspaceCheckpointFrame)
		}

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
		var token string
		e = b.trustedTx(ctx, func(tx *gorm.DB) error {
			var err error
			auth, err = b.collectorLocked(tx, c, grant, keys, suspend, resume, token)
			return err
		})
		if e != nil {
			w.WriteHeader(workspaceStageStatus(e))
			return
		}
		guard := func(ctx context.Context) error {
			return b.trustedTx(ctx, func(tx *gorm.DB) error {
				current, err := b.collectorLocked(tx, c, grant, keys, suspend, resume, token)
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
		if auth.restored.bound.Valid() {
			priorCanaries, err := keys.StoppedArtifactCanaries(auth.restored.predecessor.source.pin)
			if err != nil {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			runtimeCanaries = append(runtimeCanaries, priorCanaries...)
			// Qualify the current token before decoding restored bytes,
			// then include both historical and successor runtime canaries.
			token, e = b.GitHubCredentials().Read(ctx, auth.source.scope, auth.source.github.credential)
			if e != nil || guard(ctx) != nil {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			runtimeCanaries = append(runtimeCanaries, []byte(token))
		}

		stopped, output, e := artifact.DecodeWorkspaceCollectorTransfer(ctx, http.MaxBytesReader(w, r.Body, capBytes), proof, limits, runtimeCanaries)
		if e != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		defer clear(output)
		if grant.Suspended && !bytes.Equal(output, []byte(artifact.WorkspaceSuspendedOutput)) {
			w.WriteHeader(http.StatusForbidden)
			return
		}

		if token == "" {
			token, e = b.GitHubCredentials().Read(ctx, auth.source.scope, auth.source.github.credential)
		}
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
		if !grant.Suspended {
			if auth.restored.bound.Valid() {
				candidate, e = store.PrepareRestoredInteractiveWorkspaceCandidate(ctx, base, stopped, proof, output, auth.source.github.credential, token, auth.restored.bound, auth.interactivePin, auth.restored.predecessor.source.pin, keys)
			} else if auth.interactivePin.Generation != uuid.Nil {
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
		}
		// Suspended collection deliberately retains the freshly staged
		// authorized base until candidate+receipt+CollectorDigest commit.
		// No reviewable patch artifact is created on that branch.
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
			current, err := b.collectorLocked(tx, c, grant, keys, suspend, resume, token)
			if err != nil || current != auth || scope != auth.source.scope || session != grant.Ref.SessionID || evidence != ev {
				return ErrDenied
			}
			if grant.Suspended {
				if kind != workspace.CollectorProof || current.stoppedSuspend.CheckpointID == uuid.Nil {
					return ErrDenied
				}
				digest, err := evidence.Digest(grant.ContentMiB)
				if err != nil {
					return ErrDenied
				}
				st := current.stoppedSuspend
				x := artifact.WorkspaceCheckpointExpectation{Scope: artifact.WorkspaceCheckpointScope{SessionID: session, ExecutionID: grant.Ref.ExecutionID, OwnerID: scope.Owner, TeamID: scope.Team, Fence: grant.Ref.Fence, GrantGeneration: st.Scope.Generation, CheckpointID: st.CheckpointID}, Installation: st.Installation, Source: auth.source.github.binding, BaseCommit: auth.source.commit, Base: auth.proof, Result: proof, StageID: auth.stage, TerminalDigest: st.TerminalDigest, CollectorDigest: digest, ReservationTag: st.ReservationTag, NativeContentTag: st.NativeContentTag}
				now, err := capacity.Now(tx)
				if err != nil {
					return ErrDenied
				}
				canaries := append(append([][]byte(nil), runtimeCanaries...), []byte(token))
				defer clear(canaries[len(canaries)-1])
				_, err = suspend.workspace.PersistProvenWorkspaceCheckpoint(ctx, tx, base, stopped, x, now, time.UnixMilli(st.RetainUntilMillis), limits, canaries)
				return err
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

func (b *Broker) currentSuspendedModelPin(tx *gorm.DB, scope model.Scope, modelPin model.InteractiveModelPin) bool {
	if b == nil || !modelPin.Valid() {
		return false
	}
	var connection model.Connection
	if tx.Take(&connection, "id = ? AND owner_id = ? AND team_id = ?", modelPin.ConnectionID, scope.Owner, scope.Team).Error != nil {
		return false
	}
	connection, g, approval, err := b.loadActive(tx, scope, connection.Name)
	if err != nil || connection.ID != modelPin.ConnectionID || connection.Revision != modelPin.ConnectionRevision || g.ID != modelPin.GenerationID || approval.digest != modelPin.PolicyDigest || approval.binding.Provider != "litellm" {
		return false
	}
	_, ok := approval.binding.ModelAliases[modelPin.Alias]
	return ok
}
