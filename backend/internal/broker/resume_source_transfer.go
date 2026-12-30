package broker

import (
	"context"
	"crypto/sha256"
	"io"

	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	"gorm.io/gorm"
)

// StageRestoredGitHubSource is the private restore-aware source path. It
// never replaces the original Git proof with the restored tree proof.
// No ordinary caller can enter this path without exact successor/phase
// qualification and the independent retained checkpoint keys.
func (b *Broker) StageRestoredGitHubSource(ctx context.Context, ref SourceStageRef, parent string, limits artifact.Limits, keys *resumeStageKeys, canaries [][]byte) (*StagedGitHubSource, error) {
	expected, e := b.resumeSourceCheck(ctx, ref, keys, "")
	if e != nil {
		return nil, e
	}
	lock := b.restoreLocker(expected)
	auth, stage, until, e := b.reserveSource(ctx, ref, limits, lock)
	if e != nil {
		return nil, e
	}
	completed := false
	defer func() {
		if !completed {
			b.failSource(ref.ExecutionID, stage)
		}
	}()
	work, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	guard := b.sourceStageGuard(auth, stage, sourceStaging, lock)
	if e = guard(work); e != nil {
		return nil, e
	}
	token, e := b.GitHubCredentials().Read(work, auth.scope, auth.github.credential)
	if e != nil {
		return nil, e
	}
	if e = guard(work); e != nil {
		return nil, e
	}
	oldCanaries, e := keys.runtime.StoppedArtifactCanaries(expected.predecessor.source.pin)
	if e != nil {
		return nil, ErrDenied
	}
	defer func() {
		for _, c := range oldCanaries {
			clear(c)
		}
	}()
	tokenBytes := []byte(token)
	defer clear(tokenBytes)
	checked := append(append(append([][]byte(nil), canaries...), oldCanaries...), tokenBytes)
	source, e := b.github.StageChecked(work, parent, auth.github.binding, auth.commit, token, limits, checked, guard)
	if e != nil {
		return nil, mapGitHubError(e)
	}
	success := false
	defer func() {
		if !success {
			_ = source.Close()
		}
	}()
	base, e := artifact.EncodeSnapshotTransfer(work, io.Discard, source.Base(), source.Authorization().Tree(), limits, checked)
	if e != nil || base != expected.predecessor.partial.Base {
		return nil, ErrDenied
	}
	var frame *artifact.RestoredWorkspaceFrame
	defer func() {
		if !success && frame != nil {
			frame.Close()
		}
	}()
	e = b.trustedTx(work, func(tx *gorm.DB) error {
		// Reopen both exact candidates only after actual fresh base materialization
		// and a second current historical native/source qualification.
		current, err := b.resumeSourceLocked(tx, ref, keys, token)
		if err != nil || current != expected {
			return ErrDenied
		}
		now, err := capacity.Now(tx)
		if err != nil {
			return ErrUnavailable
		}
		frame, err = keys.workspace.OpenRestoredWorkspaceFrame(work, tx, source, current.predecessor.partial, now, limits, checked)
		if err != nil || frame == nil || frame.Proof().Base != base {
			return ErrDenied
		}
		return nil
	})
	if e != nil {
		return nil, e
	}
	restored := frame.Proof().Restored
	if e = guard(work); e != nil {
		return nil, e
	}
	if e = b.markSourceReady(work, auth, stage, base, restored, lock); e != nil {
		return nil, e
	}
	success, completed = true, true
	return &StagedGitHubSource{auth: auth, source: source, proof: restored, baseProof: base, limits: limits, stageID: stage, restored: frame, restoreQualification: &expected, restoreKeys: keys, restoreTokenFingerprint: sha256.Sum256(tokenBytes)}, nil
}

// WriteRestoredStagedSource performs one transfer under current successor
// and upstream authorization. No error may fall back to the original Git
// tree or return a positive handed-off receipt after partial delivery.
func (b *Broker) WriteRestoredStagedSource(ctx context.Context, ref SourceStageRef, staged *StagedGitHubSource, dest io.Writer, canaries [][]byte) (artifact.TransferProof, error) {
	var zero artifact.TransferProof
	if staged == nil || staged.source == nil || staged.auth.ref != ref || dest == nil || staged.auth.resume.empty() || staged.restored == nil || staged.restoreQualification == nil || staged.restoreKeys == nil {
		return zero, ErrDenied
	}
	expected := *staged.restoreQualification
	keys := staged.restoreKeys
	lock := b.restoreLocker(expected)
	until, e := b.beginSourceHandoff(ctx, staged.auth, staged.stageID, staged.proof, lock)
	if e != nil {
		// A concurrent duplicate cannot destroy a still authorized live attempt.
		checkErr := b.trustedTx(ctx, func(tx *gorm.DB) error { _, err := lock(tx, ref); return err })
		if checkErr != nil {
			b.failSource(ref.ExecutionID, staged.stageID)
			_ = staged.Close()
		}
		return zero, e
	}
	success := false
	defer func() {
		if !success {
			b.failSource(ref.ExecutionID, staged.stageID)
			_ = staged.Close()
		}
	}()
	work, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	guard := b.sourceStageGuard(staged.auth, staged.stageID, sourceTransferring, lock)
	if e = guard(work); e != nil {
		return zero, e
	}
	token, e := b.GitHubCredentials().Read(work, staged.auth.scope, staged.auth.github.credential)
	if e != nil {
		return zero, e
	}
	tokenBytes := []byte(token)
	defer clear(tokenBytes)
	// The frame was screened against the exact token from the immutable
	// source credential generation. A different secret cannot reuse it.
	if sha256.Sum256(tokenBytes) != staged.restoreTokenFingerprint {
		return zero, ErrDenied
	}
	a, e := b.github.AuthorizeChecked(work, staged.auth.github.binding, staged.auth.commit, token, guard)
	if e != nil || a != staged.source.Authorization() {
		return zero, ErrDenied
	}
	oldCanaries, e := keys.runtime.StoppedArtifactCanaries(expected.predecessor.source.pin)
	if e != nil {
		return zero, ErrDenied
	}
	defer func() {
		for _, c := range oldCanaries {
			clear(c)
		}
	}()
	checked := append(append(append([][]byte(nil), canaries...), oldCanaries...), tokenBytes)
	actual, e := artifact.Capture(work, staged.source.WorkspacePath(), staged.limits, checked)
	if e != nil {
		return zero, mapGitHubError(e)
	}
	base, e := artifact.EncodeSnapshotTransfer(work, io.Discard, actual, a.Tree(), staged.limits, checked)
	if e != nil || base != staged.baseProof || staged.restored.Proof().Base != base {
		return zero, ErrDenied
	}
	// Requalify current historical native and successor metadata before
	// exposing any bytes, even though the frame was already authenticated.
	current, e := b.resumeSourceCheck(work, ref, keys, token)
	if e != nil || current != expected {
		return zero, ErrDenied
	}
	delivered, e := staged.restored.WriteOnce(work, dest, guard)
	if e != nil || delivered != staged.proof {
		return zero, ErrDenied
	}
	final, e := b.github.AuthorizeChecked(work, staged.auth.github.binding, staged.auth.commit, token, guard)
	if e != nil || final != a {
		return zero, ErrDenied
	}
	current, e = b.resumeSourceCheck(work, ref, keys, token)
	if e != nil || current != expected || guard(work) != nil {
		return zero, ErrDenied
	}
	if e = b.finishSourceHandoff(work, staged.auth, staged.stageID, delivered, lock); e != nil {
		return zero, e
	}
	staged.handedOff.Store(true)
	success = true
	return delivered, nil
}
