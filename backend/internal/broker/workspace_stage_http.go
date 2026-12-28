package broker

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
)

const (
	workspaceStagePath    = "/workspace/v1/stage"
	workspaceStageAckPath = "/workspace/v1/stage/received"
	workspaceProofHeader  = "X-Delegrove-Snapshot-Proof"
	workspaceMediaType    = "application/octet-stream"
)

// WorkspaceStageHandler is intentionally separate from the public browser,
// inference and controller listeners. Mount only on TLS requiring the
// dedicated phase client CA. The staging parent is trusted private control
// plane scratch, never a workload path. No reusable source token enters the
// helper. Collector/result processing will use the separate collector route.
func (b *Broker) WorkspaceStageHandler(authority *workspace.PhaseVerifier, parent string) (http.Handler, error) {
	if b == nil || authority == nil || !filepath.IsAbs(parent) {
		return nil, ErrInvalid
	}
	st, e := os.Lstat(parent)
	if e != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return nil, ErrInvalid
	}
	j := workspace.New(b.db)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.URL.IsAbs() || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Content-Encoding")) != 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		credential, e := authority.Authenticate(r)
		if e != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		kind := workspace.SenderProof
		switch {
		case r.Method == http.MethodGet && r.URL.Path == workspaceStagePath:
			if len(r.Header.Values(workspaceProofHeader)) != 0 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		case r.Method == http.MethodPost && r.URL.Path == workspaceStageAckPath:
			kind = workspace.ReceiverProof
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		grant, e := j.AuthorizePhase(r.Context(), credential, kind)
		if e != nil || grant.Identity.Phase != workspace.Stage {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		ref := SourceStageRef{ExecutionID: grant.Ref.ExecutionID, SessionID: grant.Ref.SessionID, HolderID: grant.Ref.HolderID, Fence: grant.Ref.Fence, Binding: grant.Ref.Binding, phaseCredential: credential}
		if kind == workspace.ReceiverProof {
			b.ackWorkspaceStage(w, r, credential, grant, ref)
			return
		}
		limits := artifact.DefaultLimits()
		limits.TotalBytes = min(limits.TotalBytes, grant.ContentMiB<<20)
		limits.FileBytes = min(limits.FileBytes, limits.TotalBytes)
		limits.PatchBytes = min(limits.PatchBytes, limits.TotalBytes)
		staged, e := b.StageGitHubSource(r.Context(), ref, parent, limits, nil)
		if e != nil {
			w.WriteHeader(workspaceStageStatus(e))
			return
		}
		defer staged.Close()
		proof := staged.Proof()
		w.Header().Set("Content-Type", workspaceMediaType)
		w.Header().Set(workspaceProofHeader, encodeWorkspaceStageProof(proof))
		w.WriteHeader(http.StatusOK)
		got, e := b.WriteStagedSource(r.Context(), ref, staged, w, nil)
		if e != nil || got != proof {
			// A partial or otherwise unconfirmed transfer must not look like
			// a successful framed EOF to the receiver, even after headers.
			panic(http.ErrAbortHandler)
		}
		if e = staged.Close(); e != nil {
			panic(http.ErrAbortHandler)
		}
		evidence := workspaceStageEvidence(grant.Identity, staged.stageID, proof)
		e = j.RecordTransfer(r.Context(), grant.Ref, workspace.SenderProof, evidence, b.verifyWorkspaceSource(ref, proof))
		if e != nil {
			panic(http.ErrAbortHandler)
		}
	}), nil
}

func workspaceStageStatus(e error) int {
	switch {
	case errors.Is(e, ErrDenied), errors.Is(e, ErrIdentity):
		return http.StatusForbidden
	case errors.Is(e, ErrConflict):
		return http.StatusConflict
	case errors.Is(e, ErrInvalid):
		return http.StatusBadRequest
	default:
		return http.StatusServiceUnavailable
	}
}
func encodeWorkspaceStageProof(p artifact.TransferProof) string {
	raw, _ := json.Marshal(p)
	return base64.RawURLEncoding.EncodeToString(raw)
}
func decodeWorkspaceStageProof(values []string) (artifact.TransferProof, error) {
	var p artifact.TransferProof
	if len(values) != 1 || len(values[0]) > 1024 {
		return p, ErrInvalid
	}
	raw, e := base64.RawURLEncoding.Strict().DecodeString(values[0])
	if e != nil {
		return p, ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || d.Decode(new(any)) != io.EOF || encodeWorkspaceStageProof(p) != values[0] {
		return artifact.TransferProof{}, ErrInvalid
	}
	return p, nil
}
func workspaceStageEvidence(id workspace.PhaseIdentity, stage uuid.UUID, p artifact.TransferProof) workspace.TransferEvidence {
	return workspace.TransferEvidence{Identity: id, TransferID: stage, GitTree: p.GitTree, WireSHA256: p.WireSHA256, Files: p.Files, ContentBytes: p.ContentBytes}
}

// The durable handed-off source receipt independently binds the approved
// GitHub source identity, frozen commit, generation and proof. This verifier
// runs inside the same journal transaction; it never trusts an ACK's digest
// or a caller-provided source/transfer ID.
func (b *Broker) verifyWorkspaceSource(ref SourceStageRef, proof artifact.TransferProof) workspace.TransferVerifier {
	return func(tx *gorm.DB, scope model.Scope, session uuid.UUID, kind string, e workspace.TransferEvidence) error {
		auth, err := b.sourceLocked(tx, ref)
		if err != nil || auth.scope != scope || session != ref.SessionID || (kind != workspace.SenderProof && kind != workspace.ReceiverProof) || e != workspaceStageEvidence(e.Identity, e.TransferID, proof) {
			return ErrDenied
		}
		receipt, _, err := b.activeSourceLocked(tx, auth, e.TransferID, sourceHandedOff)
		if err != nil || receipt.HandedOffAt == nil || receiptProof(receipt) != proof {
			return ErrDenied
		}
		return nil
	}
}
func (b *Broker) ackWorkspaceStage(w http.ResponseWriter, r *http.Request, c workspace.PhaseCredential, g workspace.PhaseGrant, ref SourceStageRef) {
	proof, e := decodeWorkspaceStageProof(r.Header.Values(workspaceProofHeader))
	if e != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	// Select the exact prior sender receipt, then independently recheck
	// current upstream access before accepting a delayed ACK. Provider I/O is
	// outside the database transaction; the guarded checks around every GET
	// and the final locked verifier reject any changed local authority.
	var auth sourceAuthorization
	var receipt model.SourceStageReceipt
	e = b.trustedTx(r.Context(), func(tx *gorm.DB) error {
		var err error
		auth, err = b.sourceLocked(tx, ref)
		if err != nil {
			return err
		}
		if tx.Take(&receipt, "execution_id = ?", ref.ExecutionID).Error != nil || receipt.State != sourceHandedOff || receipt.HandedOffAt == nil || !sourceReceiptMatches(receipt, auth, receipt.StageID) || receiptProof(receipt) != proof {
			return ErrDenied
		}
		_, _, err = b.activeSourceLocked(tx, auth, receipt.StageID, sourceHandedOff)
		return err
	})
	if e != nil {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	work, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	guard := b.sourceStageGuard(auth, receipt.StageID, sourceHandedOff)
	if e = guard(work); e != nil {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	token, e := b.GitHubCredentials().Read(work, auth.scope, auth.github.credential)
	if e != nil || guard(work) != nil {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	verified, e := b.github.AuthorizeChecked(work, auth.github.binding, auth.commit, token, guard)
	if e != nil || verified.Commit() != auth.commit || verified.Tree() != proof.GitTree || guard(work) != nil {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	ev := workspaceStageEvidence(g.Identity, receipt.StageID, proof)
	e = workspace.New(b.db).RecordAuthenticatedTransfer(work, c, workspace.ReceiverProof, ev, b.verifyWorkspaceSource(ref, proof))
	if e != nil {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
